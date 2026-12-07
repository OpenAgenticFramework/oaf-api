# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M4: the tenant's embedding default, ``model_defaults.embedding_model`` (oaf-api#48).

Phase 3 plan Gap 2 (M06 open question 3): the model a tenant's knowledge sets embed with is a
tenant default, one per tenant so the sets stay comparable. ``ModelDefaults.embedding_model`` is the
additive contract change (oaf-kernel#168); these two columns store it, in the shape the assistant
and new-agent defaults already use: a provider id and a model name, both set or both null.

Both columns are nullable and default to null, so every existing row reads as "no embedding
default" and nothing is backfilled. ``oaf_app`` already holds table-level UPDATE on
``model_defaults`` (``0001``), which covers new columns, so no grant moves. The purge
(``purge_tenant_rows``) deletes the whole row, so it needs no change either.
"""

from alembic import op

revision = "0006_embedding_default"
down_revision = "0005_files_maintenance_login"
branch_labels = None
depends_on = None

SCHEMA = "m04_providers"

TABLE_CHANGES = (
    f"ALTER TABLE {SCHEMA}.model_defaults "
    "ADD COLUMN embedding_provider_id uuid, "
    "ADD COLUMN embedding_model text, "
    "ADD CONSTRAINT model_defaults_embedding_pair "
    "CHECK ((embedding_provider_id IS NULL) = (embedding_model IS NULL))",
)


def upgrade() -> None:
    for statement in TABLE_CHANGES:
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
