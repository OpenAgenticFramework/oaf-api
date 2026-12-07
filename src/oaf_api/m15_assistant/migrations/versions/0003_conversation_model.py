# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The model a conversation's run started on (oaf-orchestrator#6 item 2; glue#377, ruling R22).

``M15.get_assistant_definition`` answers ``provider_ref``: the provider M9 recorded in the run's
``RunScope.providers`` at start and the model resolved then, never a fresh read of M4's tenant
default. A conversation's run is long-lived, so a default changed under it would otherwise move a
running box to a provider outside the scope the broker admits.

``start_conversation`` reads the status once, hands that model to M9's ``start_run`` (which records
its provider in the run's scope) and keeps the same pair here, on the conversation row, in the
insert that creates it. Both columns are set together or not at all: a conversation from before
this revision has neither, and its run was refused at every claim (``platform.unavailable``), so
there is no live run whose definition is missing a model.

No new grant: ``oaf_app`` holds ``SELECT`` and ``INSERT`` on the whole table, and nothing updates
these columns after the insert. The event worker's column grants are unchanged.
"""

from alembic import op

revision = "0003_conversation_model"
down_revision = "0002_assistant_definers"
branch_labels = None
depends_on = None

SCHEMA = "m15_assistant"

STATEMENTS: tuple[str, ...] = (
    f"""
    ALTER TABLE {SCHEMA}.conversations
        ADD COLUMN provider_id text CHECK (provider_id ~ '^prv_[0-9a-f]{{32}}$'),
        ADD COLUMN model_name text CHECK (model_name <> ''),
        ADD CONSTRAINT conversations_model_pair
            CHECK ((provider_id IS NULL) = (model_name IS NULL))
    """,
)


def upgrade() -> None:
    for statement in STATEMENTS:
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
