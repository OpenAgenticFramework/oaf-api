# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Changing a published workflow (OpenAgenticFramework#597; contract M08 *Changing a published
workflow*).

* ``workflows.first_published_at`` -- when the workflow was first published, kept through a stop:
  a target that has ever been published asks a person before a risky change (M09
  ``CHANGE_RISK``). Backfilled from the oldest version.
* ``workflows.last_live_version`` -- the live version, or for a stopped workflow the one live when
  it stopped. A publish or a roll back moves it, a stop keeps it; the publish card's diff is
  against it. Backfilled from the live version, else the highest one.
* ``workflow_versions.content_hash`` -- the draft's content hash (``content_hash``) the version was
  published from, so "published, with unpublished changes" is one comparison. ``NULL`` for a
  version published before this revision, which is read as no unpublished change.

The outbox admits the new ``workflows.version.rolled_back`` event. All three columns are covered by
the table-level grants of ``0001_workflows``; no definer reads them.
"""

from alembic import op

revision = "0007_workflows_next_version"
down_revision = "0006_workflow_event_definers"
branch_labels = None
depends_on = None

SCHEMA = "m08_workflows"

#: Section 4's event types, with the roll back's (OpenAgenticFramework#597).
EVENT_TYPES = (
    "workflows.workflow.created",
    "workflows.workflow.deleted",
    "workflows.version.published",
    "workflows.workflow.stopped",
    "workflows.test_run.completed",
    "workflows.version.rolled_back",
)

STATEMENTS: tuple[str, ...] = (
    f"ALTER TABLE {SCHEMA}.outbox DROP CONSTRAINT outbox_type_check",
    f"ALTER TABLE {SCHEMA}.outbox ADD CONSTRAINT outbox_type_check CHECK (type IN ("
    + ", ".join(f"'{t}'" for t in EVENT_TYPES)
    + "))",
    f"ALTER TABLE {SCHEMA}.workflows ADD COLUMN first_published_at timestamptz",
    f"ALTER TABLE {SCHEMA}.workflows ADD COLUMN last_live_version integer "
    "CHECK (last_live_version IS NULL OR last_live_version >= 1)",
    f"ALTER TABLE {SCHEMA}.workflow_versions ADD COLUMN content_hash text",
    f"UPDATE {SCHEMA}.workflows w SET "
    f"first_published_at = (SELECT min(v.published_at) FROM {SCHEMA}.workflow_versions v "
    "WHERE v.workflow_id = w.id), "
    "last_live_version = COALESCE(w.current_version, "
    f"(SELECT max(v.version) FROM {SCHEMA}.workflow_versions v WHERE v.workflow_id = w.id))",
)


def upgrade() -> None:
    for statement in STATEMENTS:
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
