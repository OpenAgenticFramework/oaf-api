# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M8's section 1: the workflow tables, their walls and the module's purge (oaf-api#57).

Contract M08 section 1, every tenant table, behind the tenant wall from its first revision:

* ``workflows`` -- the draft: name, description, the graph (nodes and edges as one document) and the
  workflow settings, the state, the live version while published, the draft revision, creator,
  team and the template columns. Graph and settings are one ``jsonb`` document each because the
  contract's ``WorkflowGraph`` and ``WorkflowSettings`` are whole values a draft save replaces
  whole (section 3, ``updateWorkflowDraft``); nothing queries inside them.
* ``workflow_versions`` -- immutable frozen graphs (``FrozenWorkflow``), one per published version.
* ``workflow_test_snapshots`` -- immutable frozen drafts a test run executes and resumes on.
* ``version_references`` -- who pins which workflow version (sub-workflow, error workflow,
  template). Its key to ``workflow_versions`` has no ``ON DELETE`` action, so a version something
  still pins cannot be deleted.
* ``edit_locks`` -- the kernel lock rule's store, as M6's (``version`` is the compare-and-set token;
  a released lock keeps its row).
* ``pinned_samples``, ``workflow_tests``, ``workflow_test_results`` -- section 1's sample and test
  tables, created here so the walls of every M8 table are decided in one place; their routes are
  phase 4 Tasks 1c and 7b, which grant the application login what they write.
* ``outbox`` -- section 4's events, commit-safe as M6's: ``xact`` is stamped by a trigger.

**The walls** are M6's, clause for clause. Every table refuses a ``delegation`` every write and a
``file_link`` everything. ``workflows`` and ``workflow_versions`` carry a ``FOR SELECT`` policy
that gives a delegation the reads section 3 admits it to (``listWorkflows``, ``getWorkflow``, the
two version reads) and the ``job`` credential its reads (``current_published`` and
``trigger_nodes`` under a trigger firing's job); ``edit_locks``' read policy admits a delegation
(``getWorkflow`` shows the lock) and refuses the job. **Only ``workflow_test_results`` and
``outbox`` admit the job for writing** (section 1; the ruling of 2026-10-29), so every other wall
refuses it.

**A published version is never edited or deleted** (rules 10): the application login holds
``SELECT`` and ``INSERT`` on ``workflow_versions`` and nothing else, and a trigger owned by the
migration owner refuses an ``UPDATE`` from anyone and a ``DELETE`` unless M2 has claimed the
tenant's purge. A test snapshot is never rewritten either.

**The purge** (list A): ``m08_workflows.purge_tenant_rows(uuid)``, in this revision with the tables,
so no release has M8 rows that the grace-end purge could not remove (oaf-api#368's fail-closed
rule). Owned by the purge owner, which bypasses the wall and holds ``SELECT, DELETE`` on this
module's tenant tables alone, and executable by the maintenance role and the files-maintenance
login, as M5's and M6's early purges are.

**Not here, and why.** The outbox reader and event-job definers (A76, A77) have owners on the phase
4 roster, which this phase 2 release's bootstrap does not create; they arrive with phase 4 Task 12.
Until then the events are written and kept, and no consumer reads them. ``node_kinds`` (an
installation table) waits for the first upgrade that ships a kind version 2: the v1 catalogue is
the kernel's ``CATALOGUE_V1``, which ``listNodeKinds`` serves as it is.

**No foreign key leaves this schema** (rules 4): users, teams, runs and files of other modules are
plain columns in their boundary form or a bare ``uuid``.
"""

from alembic import op

from oaf_api.db.guard.manifest import FILES_MAINTENANCE

revision = "0001_workflows"
down_revision = None
branch_labels = None
depends_on = None

SCHEMA = "m08_workflows"
LOGIN = FILES_MAINTENANCE

NO_FILE_LINK = "(SELECT oaf.current_credential_kind()) IS DISTINCT FROM 'file_link'"
NO_JOB = "(SELECT oaf.current_credential_kind()) IS DISTINCT FROM 'job'"
NO_DELEGATION = "(SELECT oaf.current_credential_kind()) IS DISTINCT FROM 'delegation'"
TENANT = "tenant_id = (SELECT oaf.current_tenant())"
NO_DELEGATION_NO_LINK = f"{TENANT} AND {NO_DELEGATION} AND {NO_FILE_LINK}"
NO_DELEGATION_NO_JOB_NO_LINK = f"{TENANT} AND {NO_DELEGATION} AND {NO_JOB} AND {NO_FILE_LINK}"
TENANT_NO_LINK = f"{TENANT} AND {NO_FILE_LINK}"
TENANT_NO_JOB_NO_LINK = f"{TENANT} AND {NO_JOB} AND {NO_FILE_LINK}"

# Section 1: the tables whose wall admits the job credential for writing, and those that refuse it.
JOB_TABLES = ("workflow_test_results", "outbox")
NO_JOB_TABLES = (
    "workflows",
    "workflow_versions",
    "workflow_test_snapshots",
    "version_references",
    "edit_locks",
    "pinned_samples",
    "workflow_tests",
)
TENANT_TABLES = (*NO_JOB_TABLES, *JOB_TABLES)
# The tables with a ``FOR SELECT`` policy, and the clause of each.
READ_POLICIES = {
    "workflows": TENANT_NO_LINK,
    "workflow_versions": TENANT_NO_LINK,
    "edit_locks": TENANT_NO_JOB_NO_LINK,
}

# Section 4's event types, exactly.
EVENT_TYPES = (
    "workflows.workflow.created",
    "workflows.workflow.deleted",
    "workflows.version.published",
    "workflows.workflow.stopped",
    "workflows.test_run.completed",
)
STATES = ("draft", "published", "deleted")
REFERRER_KINDS = ("workflow", "agent", "template")
# Every M8 table with a tenant_id, children before their parents: the purge's order.
PURGED_TABLES = (
    "outbox",
    "version_references",
    "workflow_test_results",
    "workflow_tests",
    "pinned_samples",
    "workflow_test_snapshots",
    "edit_locks",
    "workflow_versions",
    "workflows",
)


def _in(values: tuple[str, ...]) -> str:
    return ", ".join(f"'{v}'" for v in values)


TABLES: tuple[str, ...] = (
    # The migrate step has already created this module's schema (ADR 0010 point 3).
    f"""
    CREATE TABLE {SCHEMA}.workflows (
        id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id uuid NOT NULL,
        -- Set only when the workflow is template-owned (ADR 0014).
        installation_id uuid,
        name text NOT NULL CHECK (length(name) BETWEEN 1 AND 120),
        description text NOT NULL DEFAULT '' CHECK (length(description) <= 2000),
        -- ``WorkflowGraph`` and ``WorkflowSettings`` as JSON (section 2).
        graph jsonb NOT NULL DEFAULT '{{"nodes": [], "edges": []}}'::jsonb
            CHECK (jsonb_typeof(graph) = 'object'
                   AND jsonb_typeof(graph -> 'nodes') = 'array'
                   AND jsonb_typeof(graph -> 'edges') = 'array'),
        settings jsonb NOT NULL DEFAULT '{{}}'::jsonb CHECK (jsonb_typeof(settings) = 'object'),
        state text NOT NULL DEFAULT 'draft' CHECK (state IN ({_in(STATES)})),
        -- The live version while published; NULL while a draft (stop makes it a draft again).
        current_version integer CHECK (current_version IS NULL OR current_version >= 1),
        -- The draft revision: an integer, monotonic per workflow (the ETag, and the revision an
        -- approval names, as M9's ``ConfirmedCall.revision``).
        draft_revision bigint NOT NULL DEFAULT 1 CHECK (draft_revision >= 1),
        created_by text NOT NULL CHECK (length(created_by) BETWEEN 1 AND 80),
        team_id uuid,
        template_digest text,
        deleted_at timestamptz,
        created_at timestamptz NOT NULL DEFAULT now(),
        updated_at timestamptz NOT NULL DEFAULT now(),
        CHECK ((state = 'published') = (current_version IS NOT NULL)),
        CHECK ((state = 'deleted') = (deleted_at IS NOT NULL)),
        UNIQUE (tenant_id, id)
    )
    """,
    f"CREATE INDEX workflows_by_tenant ON {SCHEMA}.workflows (tenant_id, created_at, id)",
    f"""
    CREATE TABLE {SCHEMA}.workflow_versions (
        tenant_id uuid NOT NULL,
        workflow_id uuid NOT NULL,
        version integer NOT NULL CHECK (version >= 1),
        installation_id uuid,
        -- The whole ``FrozenWorkflow``, as one immutable document.
        frozen jsonb NOT NULL CHECK (jsonb_typeof(frozen) = 'object'),
        tests_overridden boolean NOT NULL DEFAULT false,
        published_by text NOT NULL CHECK (length(published_by) BETWEEN 1 AND 80),
        published_at timestamptz NOT NULL DEFAULT now(),
        PRIMARY KEY (tenant_id, workflow_id, version),
        FOREIGN KEY (tenant_id, workflow_id)
            REFERENCES {SCHEMA}.workflows (tenant_id, id) ON DELETE CASCADE
    )
    """,
    f"""
    CREATE TABLE {SCHEMA}.workflow_test_snapshots (
        id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id uuid NOT NULL,
        workflow_id uuid NOT NULL,
        draft_revision bigint NOT NULL CHECK (draft_revision >= 1),
        frozen jsonb NOT NULL CHECK (jsonb_typeof(frozen) = 'object'),
        created_by text NOT NULL CHECK (length(created_by) BETWEEN 1 AND 80),
        created_at timestamptz NOT NULL DEFAULT now(),
        UNIQUE (tenant_id, id),
        FOREIGN KEY (tenant_id, workflow_id)
            REFERENCES {SCHEMA}.workflows (tenant_id, id) ON DELETE CASCADE
    )
    """,
    f"""
    CREATE TABLE {SCHEMA}.version_references (
        tenant_id uuid NOT NULL,
        referrer_kind text NOT NULL CHECK (referrer_kind IN ({_in(REFERRER_KINDS)})),
        -- The referrer in its boundary form (``wf_``, ``agt_`` or a template installation's id).
        referrer_id text NOT NULL CHECK (length(referrer_id) BETWEEN 1 AND 80),
        -- NULL for a template installation (section 2, ``Referrer.version``).
        referrer_version integer CHECK (referrer_version IS NULL OR referrer_version >= 1),
        workflow_id uuid NOT NULL,
        version integer NOT NULL CHECK (version >= 1),
        created_at timestamptz NOT NULL DEFAULT now(),
        UNIQUE NULLS NOT DISTINCT
            (tenant_id, referrer_kind, referrer_id, referrer_version, workflow_id, version),
        -- No ON DELETE action: a referenced version cannot be deleted until its referrer releases
        -- it (rules 10, 13).
        FOREIGN KEY (tenant_id, workflow_id, version)
            REFERENCES {SCHEMA}.workflow_versions (tenant_id, workflow_id, version)
    )
    """,
    f"CREATE INDEX version_references_by_version ON {SCHEMA}.version_references "
    "(tenant_id, workflow_id, version)",
    f"""
    CREATE TABLE {SCHEMA}.edit_locks (
        tenant_id uuid NOT NULL,
        workflow_id uuid NOT NULL,
        holder_user_id text NOT NULL CHECK (length(holder_user_id) BETWEEN 1 AND 80),
        acquired_at timestamptz NOT NULL DEFAULT now(),
        last_renewed_at timestamptz NOT NULL DEFAULT now(),
        version bigint NOT NULL DEFAULT 1 CHECK (version >= 1),
        released_at timestamptz,
        PRIMARY KEY (tenant_id, workflow_id),
        FOREIGN KEY (tenant_id, workflow_id)
            REFERENCES {SCHEMA}.workflows (tenant_id, id) ON DELETE CASCADE
    )
    """,
    f"""
    CREATE TABLE {SCHEMA}.pinned_samples (
        id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id uuid NOT NULL,
        workflow_id uuid NOT NULL,
        node_id text NOT NULL CHECK (node_id ~ '^[a-z][a-z0-9_]{{0,63}}$'),
        source_run_id text NOT NULL CHECK (length(source_run_id) BETWEEN 1 AND 80),
        item_count integer NOT NULL CHECK (item_count >= 0),
        -- The items inline, or a file of M18 when over the run's item-reference threshold.
        items jsonb CHECK (items IS NULL OR jsonb_typeof(items) = 'array'),
        file_id text CHECK (file_id IS NULL OR length(file_id) BETWEEN 1 AND 80),
        created_by text NOT NULL CHECK (length(created_by) BETWEEN 1 AND 80),
        created_at timestamptz NOT NULL DEFAULT now(),
        CHECK ((items IS NULL) <> (file_id IS NULL)),
        UNIQUE (tenant_id, id),
        FOREIGN KEY (tenant_id, workflow_id)
            REFERENCES {SCHEMA}.workflows (tenant_id, id) ON DELETE CASCADE
    )
    """,
    f"""
    CREATE TABLE {SCHEMA}.workflow_tests (
        id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id uuid NOT NULL,
        workflow_id uuid NOT NULL,
        name text NOT NULL CHECK (length(name) BETWEEN 1 AND 200),
        -- NULL: the assertions apply to the run's output; otherwise to that node's items.
        node_id text CHECK (node_id IS NULL OR node_id ~ '^[a-z][a-z0-9_]{{0,63}}$'),
        -- The kernel's shared ``TestCase``: input plus assertions.
        test_case jsonb NOT NULL CHECK (jsonb_typeof(test_case) = 'object'),
        created_by text NOT NULL CHECK (length(created_by) BETWEEN 1 AND 80),
        created_at timestamptz NOT NULL DEFAULT now(),
        updated_at timestamptz NOT NULL DEFAULT now(),
        UNIQUE (tenant_id, id),
        FOREIGN KEY (tenant_id, workflow_id)
            REFERENCES {SCHEMA}.workflows (tenant_id, id) ON DELETE CASCADE
    )
    """,
    f"""
    CREATE TABLE {SCHEMA}.workflow_test_results (
        id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id uuid NOT NULL,
        workflow_id uuid NOT NULL,
        test_id uuid NOT NULL,
        test_snapshot_id uuid,
        run_id text NOT NULL CHECK (length(run_id) BETWEEN 1 AND 80),
        passed boolean NOT NULL,
        failures jsonb NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(failures) = 'array'),
        created_at timestamptz NOT NULL DEFAULT now(),
        UNIQUE (tenant_id, id),
        -- One outcome per test per run: the event job is retried, never doubled.
        UNIQUE (tenant_id, test_id, run_id),
        FOREIGN KEY (tenant_id, workflow_id)
            REFERENCES {SCHEMA}.workflows (tenant_id, id) ON DELETE CASCADE,
        FOREIGN KEY (tenant_id, test_id)
            REFERENCES {SCHEMA}.workflow_tests (tenant_id, id) ON DELETE CASCADE
    )
    """,
    f"""
    CREATE TABLE {SCHEMA}.outbox (
        seq bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
        id uuid NOT NULL UNIQUE DEFAULT gen_random_uuid(),
        tenant_id uuid NOT NULL,
        type text NOT NULL CHECK (type IN ({_in(EVENT_TYPES)})),
        actor_kind text NOT NULL,
        actor_id text NOT NULL,
        payload jsonb NOT NULL CHECK (jsonb_typeof(payload) = 'object'),
        created_at timestamptz NOT NULL DEFAULT now(),
        xact xid8 NOT NULL DEFAULT pg_current_xact_id()
    )
    """,
    f"CREATE INDEX outbox_xact_seq_idx ON {SCHEMA}.outbox (xact, seq)",
)

# Trigger functions, not definers: each runs as whoever writes the row, owned by the migration
# owner, which is what makes the refusal hold against the owner too.
TRIGGERS: tuple[str, ...] = (
    """CREATE FUNCTION m08_workflows.outbox_stamp_xact() RETURNS trigger
LANGUAGE plpgsql VOLATILE SET search_path = pg_catalog AS $$
BEGIN
  IF TG_OP = 'UPDATE' THEN
    IF NEW.xact IS DISTINCT FROM OLD.xact THEN
      RAISE EXCEPTION 'outbox: xact cannot change' USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
  END IF;
  NEW.xact := pg_current_xact_id();
  RETURN NEW;
END
$$""",
    f"REVOKE EXECUTE ON FUNCTION {SCHEMA}.outbox_stamp_xact() FROM PUBLIC",
    f"CREATE TRIGGER outbox_stamp_xact BEFORE INSERT OR UPDATE OF xact ON {SCHEMA}.outbox "
    "FOR EACH ROW EXECUTE FUNCTION m08_workflows.outbox_stamp_xact()",
    # A published version, and a test's frozen draft, is never rewritten, by anyone (rules 10). A
    # published version is never deleted either, so its key cannot be written again with other
    # content; a tenant's versions go only with the purge M2 has claimed for that tenant.
    """CREATE FUNCTION m08_workflows.frozen_workflow_immutable() RETURNS trigger
LANGUAGE plpgsql VOLATILE SET search_path = pg_catalog AS $$
BEGIN
  IF TG_OP = 'DELETE' AND TG_TABLE_NAME = 'workflow_versions' THEN
    IF COALESCE(oaf.tenant_purge_claimed(OLD.tenant_id), false) THEN
      RETURN OLD;
    END IF;
    RAISE EXCEPTION 'a published workflow version is never deleted' USING ERRCODE = '42501';
  END IF;
  RAISE EXCEPTION 'a frozen workflow is immutable' USING ERRCODE = '42501';
END
$$""",
    f"REVOKE EXECUTE ON FUNCTION {SCHEMA}.frozen_workflow_immutable() FROM PUBLIC",
    "CREATE TRIGGER frozen_workflow_immutable BEFORE UPDATE OR DELETE "
    f"ON {SCHEMA}.workflow_versions "
    "FOR EACH ROW EXECUTE FUNCTION m08_workflows.frozen_workflow_immutable()",
    "CREATE TRIGGER frozen_workflow_immutable BEFORE UPDATE "
    f"ON {SCHEMA}.workflow_test_snapshots "
    "FOR EACH ROW EXECUTE FUNCTION m08_workflows.frozen_workflow_immutable()",
)


def _walls() -> list[str]:
    statements: list[str] = []
    for table in TENANT_TABLES:
        wall = NO_DELEGATION_NO_LINK if table in JOB_TABLES else NO_DELEGATION_NO_JOB_NO_LINK
        statements += [
            f"ALTER TABLE {SCHEMA}.{table} ENABLE ROW LEVEL SECURITY",
            f"ALTER TABLE {SCHEMA}.{table} FORCE ROW LEVEL SECURITY",
            f"CREATE POLICY tenant_wall ON {SCHEMA}.{table} USING ({wall}) WITH CHECK ({wall})",
        ]
        read = READ_POLICIES.get(table)
        if read is not None:
            statements.append(
                f"CREATE POLICY tenant_read ON {SCHEMA}.{table} FOR SELECT USING ({read})"
            )
    return statements


# At module level, so the guard's attribution test can read them.
GRANTS: tuple[str, ...] = (
    f"REVOKE ALL ON SCHEMA {SCHEMA} FROM PUBLIC",
    # The API login serves every public route of this module.
    f"GRANT USAGE ON SCHEMA {SCHEMA} TO oaf_app",
    f"GRANT SELECT, INSERT, UPDATE, DELETE ON {SCHEMA}.workflows, {SCHEMA}.edit_locks TO oaf_app",
    # Append-only: a frozen version is a record of what was published.
    f"GRANT SELECT, INSERT ON {SCHEMA}.workflow_versions TO oaf_app",
    f"GRANT SELECT, INSERT, DELETE ON {SCHEMA}.version_references TO oaf_app",
    # R38: no application role reads an outbox; consumers use A76 (phase 4 Task 12).
    f"GRANT INSERT (tenant_id, type, actor_kind, actor_id, payload) ON {SCHEMA}.outbox TO oaf_app",
    # The purge owner and the files-maintenance login enter the schema for the purge alone.
    f"GRANT USAGE ON SCHEMA {SCHEMA} TO oaf_purge, {LOGIN}",
    "GRANT SELECT, DELETE ON "
    + ", ".join(f"{SCHEMA}.{t}" for t in PURGED_TABLES)
    + " TO oaf_purge",
)

PURGE = """CREATE FUNCTION m08_workflows.purge_tenant_rows(p_tenant uuid) RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
  IF p_tenant IS NULL OR NOT COALESCE(oaf.tenant_purge_claimed(p_tenant), false) THEN
    RAISE EXCEPTION 'purge_tenant_rows: the purge is not claimed' USING ERRCODE = '42501';
  END IF;
  DELETE FROM m08_workflows.outbox o WHERE o.tenant_id = p_tenant;
  DELETE FROM m08_workflows.version_references r WHERE r.tenant_id = p_tenant;
  DELETE FROM m08_workflows.workflow_test_results r WHERE r.tenant_id = p_tenant;
  DELETE FROM m08_workflows.workflow_tests t WHERE t.tenant_id = p_tenant;
  DELETE FROM m08_workflows.pinned_samples s WHERE s.tenant_id = p_tenant;
  DELETE FROM m08_workflows.workflow_test_snapshots s WHERE s.tenant_id = p_tenant;
  DELETE FROM m08_workflows.edit_locks l WHERE l.tenant_id = p_tenant;
  DELETE FROM m08_workflows.workflow_versions v WHERE v.tenant_id = p_tenant;
  DELETE FROM m08_workflows.workflows w WHERE w.tenant_id = p_tenant;
END
$$"""

PURGE_SIGNATURE = f"{SCHEMA}.purge_tenant_rows(uuid)"

# The momentary grant (oaf-api#21): ownership moves to the purge owner, which then grants EXECUTE
# itself, since a grant made while oaf_owner still owned the function would go with the ownership.
OWNERS: tuple[str, ...] = (
    f"REVOKE EXECUTE ON FUNCTION {PURGE_SIGNATURE} FROM PUBLIC",
    "GRANT oaf_purge TO oaf_owner WITH INHERIT FALSE, SET TRUE",
    f"GRANT CREATE ON SCHEMA {SCHEMA} TO oaf_purge",
    f"ALTER FUNCTION {PURGE_SIGNATURE} OWNER TO oaf_purge",
    f"REVOKE CREATE ON SCHEMA {SCHEMA} FROM oaf_purge",
    "SET ROLE oaf_purge",
    f"GRANT EXECUTE ON FUNCTION {PURGE_SIGNATURE} TO oaf_maint, {LOGIN}",
    "RESET ROLE",
    "REVOKE oaf_purge FROM oaf_owner",
)


def upgrade() -> None:
    for statement in (*TABLES, *TRIGGERS, *_walls(), *GRANTS, PURGE, *OWNERS):
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
