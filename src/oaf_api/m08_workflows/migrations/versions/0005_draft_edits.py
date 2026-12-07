# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M8's draft edit history: what each draft write replaced, for the assistant's undo (oaf-api#53).

The ``workflows.draft.updated`` audit entry names the changed fields and the revision on each side,
never their values: a graph carries code node source and settings text, which can hold a secret
(oaf-api#503). So the undo of an ``updateWorkflowDraft`` cannot be derived from the audit. It comes
from here instead.

``draft_edits`` -- one row per ``updateWorkflowDraft``, written in the transaction of the write:
the fields it changed and **their values at the revision before it** (``before``), with both
revisions. M15's undo reads the row of the revision a change left, under the undoing user's own
session, and sends those values back with ``If-Match`` on that revision, so a draft that moved since
is never overwritten. Only the latest few edits of a workflow are kept
(``service.DRAFT_EDITS_KEPT``): an undo is possible only while the draft is still at the revision
the change left, so an older row can never be used.

Behind the wall every other M08 table that refuses the ``job`` has: ``ENABLE`` and ``FORCE``
row-level security, one policy refusing a delegation, a ``job`` and a ``file_link``. The tenant
is in every key, and the foreign key to ``workflows`` carries it, so an edit never names another
tenant's workflow. **The purge** needs no change: ``purge_tenant_rows`` deletes the tenant's
workflows, and the ``ON DELETE CASCADE`` removes their edits with them.

``oaf_app`` gets ``SELECT``, ``INSERT`` and ``DELETE`` (the write inserts and prunes; undo reads).
No ``UPDATE``: an edit is a record of what was, never rewritten. No foreign key leaves the schema.
"""

from alembic import op

revision = "0005_draft_edits"
down_revision = "0004_sample_run_input"
branch_labels = None
depends_on = None

SCHEMA = "m08_workflows"

NO_DELEGATION_NO_JOB_NO_LINK = (
    "tenant_id = (SELECT oaf.current_tenant()) "
    "AND (SELECT oaf.current_credential_kind()) IS DISTINCT FROM 'delegation' "
    "AND (SELECT oaf.current_credential_kind()) IS DISTINCT FROM 'job' "
    "AND (SELECT oaf.current_credential_kind()) IS DISTINCT FROM 'file_link'"
)

#: The draft fields ``updateWorkflowDraft`` writes.
FIELDS = ("name", "description", "graph", "settings")

TABLES: tuple[str, ...] = (
    f"""
    CREATE TABLE {SCHEMA}.draft_edits (
        tenant_id uuid NOT NULL,
        workflow_id uuid NOT NULL,
        revision_before bigint NOT NULL CHECK (revision_before >= 1),
        revision_after bigint NOT NULL,
        changed text[] NOT NULL CHECK (
            cardinality(changed) BETWEEN 1 AND {len(FIELDS)}
            AND changed <@ ARRAY[{", ".join(f"'{f}'" for f in FIELDS)}]::text[]
        ),
        before jsonb NOT NULL CHECK (jsonb_typeof(before) = 'object'),
        actor_id text NOT NULL CHECK (length(actor_id) BETWEEN 1 AND 80),
        created_at timestamptz NOT NULL DEFAULT now(),
        CHECK (revision_after = revision_before + 1),
        PRIMARY KEY (tenant_id, workflow_id, revision_after),
        FOREIGN KEY (tenant_id, workflow_id)
            REFERENCES {SCHEMA}.workflows (tenant_id, id) ON DELETE CASCADE
    )
    """,
)

WALL: tuple[str, ...] = (
    f"ALTER TABLE {SCHEMA}.draft_edits ENABLE ROW LEVEL SECURITY",
    f"ALTER TABLE {SCHEMA}.draft_edits FORCE ROW LEVEL SECURITY",
    f"CREATE POLICY tenant_wall ON {SCHEMA}.draft_edits "
    f"USING ({NO_DELEGATION_NO_JOB_NO_LINK}) WITH CHECK ({NO_DELEGATION_NO_JOB_NO_LINK})",
)

# At module level, so the guard's attribution test can read them.
GRANTS: tuple[str, ...] = (f"GRANT SELECT, INSERT, DELETE ON {SCHEMA}.draft_edits TO oaf_app",)


def upgrade() -> None:
    for statement in (*TABLES, *WALL, *GRANTS):
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
