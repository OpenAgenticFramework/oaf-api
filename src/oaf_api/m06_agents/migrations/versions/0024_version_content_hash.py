# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The hash of the draft each published version was frozen from (oaf-api#132, contract M06
*Amendments (2026-11-27, OpenAgenticFramework#597)* point 5).

``content_hash`` on ``agent_versions``: publish writes it, and ``unpublished_changes`` compares it
with the draft's. Null on every version published before this revision. The live ones are filled
by ``oaf-frozen-generation-backfill`` (``backfill_content_hash``), not here: the hash is this
release's own reading of the draft, over columns a later revision may add.

**The immutability trigger admits one more update**: ``content_hash`` of a version from null to a
value, with every other column unchanged. Test snapshots have no such column and are as before.
"""

from alembic import op

revision = "0024_version_content_hash"
down_revision = "0023_narrow_bypass_reads"
branch_labels = None
depends_on = None

SCHEMA = "m06_agents"

COLUMN = (
    f"ALTER TABLE {SCHEMA}.agent_versions ADD COLUMN content_hash text "
    "CHECK (content_hash ~ '^sha256:[0-9a-f]{64}$')"
)

IMMUTABLE = """CREATE OR REPLACE FUNCTION m06_agents.frozen_definition_immutable() RETURNS trigger
LANGUAGE plpgsql VOLATILE SET search_path = pg_catalog AS $$
BEGIN
  IF TG_OP = 'DELETE' AND TG_TABLE_NAME = 'agent_versions' THEN
    IF COALESCE(oaf.tenant_purge_claimed(OLD.tenant_id), false) THEN
      RETURN OLD;
    END IF;
    RAISE EXCEPTION 'a published agent version is never deleted' USING ERRCODE = '42501';
  END IF;
  -- OpenAgenticFramework#34: the backfill sets a missing generation once; nothing else changes.
  IF TG_OP = 'UPDATE' AND OLD.release_generation IS NULL AND NEW.release_generation IS NOT NULL
     AND (to_jsonb(NEW) - 'release_generation') = (to_jsonb(OLD) - 'release_generation') THEN
    RETURN NEW;
  END IF;
  -- oaf-api#132: the same for a missing content hash. Nested: a test snapshot has no such column.
  IF TG_OP = 'UPDATE' AND TG_TABLE_NAME = 'agent_versions' THEN
    IF OLD.content_hash IS NULL AND NEW.content_hash IS NOT NULL
       AND (to_jsonb(NEW) - 'content_hash') = (to_jsonb(OLD) - 'content_hash') THEN
      RETURN NEW;
    END IF;
  END IF;
  RAISE EXCEPTION 'a frozen agent definition is immutable' USING ERRCODE = '42501';
END
$$"""


def upgrade() -> None:
    for statement in (COLUMN, IMMUTABLE):
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
