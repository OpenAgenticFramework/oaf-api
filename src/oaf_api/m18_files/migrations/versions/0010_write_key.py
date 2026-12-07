# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M18: ``files.write_key``, one live file per owner and key (OpenAgenticFramework#655).

A workflow box passes its ledger key when it reserves a file, so a step made again reserves the same
row instead of a second one. The index is the rule: partial, so a row with no key is untouched by
it and a tombstoned row leaves its key free. No grant changes: the API already inserts and reads
whole ``files`` rows, the key is never updated, and no other role reads it by name.

Forward only, as every revision is (ADR 0010 point 9).
"""

from alembic import op

revision = "0010_write_key"
down_revision = "0009_phase4"
branch_labels = None
depends_on = None

SCHEMA = "m18_files"

STATEMENTS: tuple[str, ...] = (
    f"ALTER TABLE {SCHEMA}.files ADD COLUMN write_key text "
    "CHECK (char_length(write_key) BETWEEN 1 AND 200)",
    f"CREATE UNIQUE INDEX files_write_key_idx ON {SCHEMA}.files "
    "(tenant_id, owner_kind, owner_id, write_key) "
    "WHERE write_key IS NOT NULL AND state <> 'tombstoned'",
)


def upgrade() -> None:
    for statement in STATEMENTS:
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
