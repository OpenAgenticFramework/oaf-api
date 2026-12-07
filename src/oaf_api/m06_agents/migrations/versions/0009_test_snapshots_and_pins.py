# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Test snapshots and the publish pins of child agents and knowledge (oaf-api#47, slice 2).

* ``agent_test_snapshots``: the application login may insert a snapshot
  (``freeze_draft_for_test``) and read one back (``get_test_snapshot``). Never update or delete:
  a snapshot is immutable (``0006_agents_phase3``'s trigger) and is kept (P3S-13).
* ``version_references.referrer_kind`` gains ``test_snapshot``: a test snapshot holds the child
  versions it pinned while its run can still resolve them, the way a published version does, so
  a child deleted during a test does not take the version out from under the run.
* ``knowledge_sets``: the application login may read a set's status and token count, the two
  facts publish decides from (``agent.knowledge_not_ready``; ADR 0005 rule 1's mode), and the
  tenant column its wall reads. Nothing else of the set, and no write: ingestion writes it.
"""

from alembic import op

revision = "0009_test_snapshots_and_pins"
down_revision = "0008_agents_lifecycle"
branch_labels = None
depends_on = None

SCHEMA = "m06_agents"

STATEMENTS: tuple[str, ...] = (
    f"ALTER TABLE {SCHEMA}.version_references "
    "DROP CONSTRAINT version_references_referrer_kind_check",
    f"ALTER TABLE {SCHEMA}.version_references ADD CONSTRAINT "
    "version_references_referrer_kind_check CHECK (referrer_kind IN "
    "('agent', 'workflow', 'template', 'test_snapshot'))",
    f"GRANT SELECT, INSERT ON {SCHEMA}.agent_test_snapshots TO oaf_app",
    f"GRANT SELECT (tenant_id, id, status, token_count) ON {SCHEMA}.knowledge_sets TO oaf_app",
)


def upgrade() -> None:
    for statement in STATEMENTS:
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
