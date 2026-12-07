# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The run an audit entry was written under (oaf-api#485).

``query_audit`` admits a ``run`` credential to its own run's entries only, by request id (contract
M13 section 2, ruling R19: "entries written under that same run's credential"). Until now that was
read off the entry's actor, which is the run for an ordinary run -- but the meta assistant's run
acts for its user (R12), and M01's source table makes the actor of what it writes that **user**,
with source ``assistant``. So the assistant's own entries were never its own to read, and M15
could record none of its changes.

``run_id`` is the run whose credential wrote the entry: set by ``record_audit`` in the insert
statement from the credential in scope (``oaf.current_credential_kind()``,
``oaf.current_subject()``), never from a value a caller passes, and null for every other kind.
Entries written before this revision have none; a run still reads those by its actor, as before.
The index serves the run's one read: its entries of one request.
"""

from alembic import op

revision = "0014_audit_run_id"
down_revision = "0013_notification_deliveries"
branch_labels = None
depends_on = None

SCHEMA = "m13_observability"

STATEMENTS = (
    f"ALTER TABLE {SCHEMA}.audit_entries "
    "ADD COLUMN run_id text CHECK (run_id ~ '^run_[0-9a-f]{32}$')",
    f"CREATE INDEX audit_entries_run_request ON {SCHEMA}.audit_entries "
    "(tenant_id, run_id, request_id) WHERE run_id IS NOT NULL",
)


def upgrade() -> None:
    for statement in STATEMENTS:
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
